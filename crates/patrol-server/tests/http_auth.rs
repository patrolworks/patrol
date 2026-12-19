mod support;

use patrol_auth::PAT_DEFAULT_TTL_MS;
use patrol_server::{start, ServerConfig};
use support::*;

fn run_async<F: std::future::Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn origin_for(addr: std::net::SocketAddr) -> String {
    format!("http://127.0.0.1:{}", addr.port())
}

#[test]
fn health_host_matrix_cors_and_unknown_routes() {
    run_async(async {
        let dir = TestDir::new("health");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");

        for valid_host in [
            host.clone(),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
        ] {
            let response = request_with_host(
                addr,
                "GET",
                "/api/health",
                Some(valid_host.as_str()),
                &[],
                None,
            );
            assert_eq!(
                response.status,
                200,
                "{valid_host}: {}",
                response.body_text()
            );
            assert_eq!(response.body_text(), r#"{"status":"ok"}"#);
            assert_eq!(response.header("content-type"), Some("application/json"));
            assert!(response.header("set-cookie").is_none());
            assert!(response
                .headers
                .iter()
                .all(|(name, _)| !name.to_ascii_lowercase().starts_with("access-control-")));
            // No version, path or machine path in health body.
            let body = response.body_text();
            assert!(!body.contains(env!("CARGO_PKG_VERSION")));
            assert!(!body.contains(&state.to_string_lossy().to_string()));
            assert!(!body.contains("patrol"));
        }
        // Missing/duplicate/invalid Host headers are rejected.
        for (host_value, label) in [
            (None, "missing host"),
            (Some(""), "empty host"),
            (Some("127.0.0.1:1"), "wrong port"),
            (Some("127.0.0.1"), "missing port"),
            (Some("0.0.0.0:8080"), "unspecified"),
            (Some("evil.example:8080"), "dns host"),
            (Some("LOCALHOST:8080"), "uppercase host"),
            (Some("127.0.0.1:8080, localhost:8080"), "combined"),
        ] {
            let response = request_with_host(addr, "GET", "/api/health", host_value, &[], None);
            assert_eq!(response.status, 403, "{label}: {}", response.body_text());
            assert!(response
                .headers
                .iter()
                .all(|(name, _)| !name.to_ascii_lowercase().starts_with("access-control-")));
        }
        let request_bytes = format!(
            "GET /api/health HTTP/1.1\r\nHost: {host}\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        let duplicate = raw_response(addr, request_bytes.as_bytes());
        assert_eq!(duplicate.status, 403, "{}", duplicate.body_text());

        // OPTIONS/preflight is rejected without CORS headers.
        for path in ["/api/health", "/api/auth/login", "/api/cards"] {
            let response = request(addr, "OPTIONS", path, &[], None);
            assert_eq!(response.status, 403, "{path}");
            assert!(response
                .headers
                .iter()
                .all(|(name, _)| !name.to_ascii_lowercase().starts_with("access-control-")));
        }
        // Unknown route/known path wrong method.
        let unknown = request(addr, "GET", "/api/nope", &[], None);
        assert_eq!(unknown.status, 404);
        assert_eq!(unknown.json()["error"]["code"], "not_found");
        let wrong_method = request(addr, "POST", "/api/health", &[], Some("{}"));
        assert_eq!(wrong_method.status, 405);
        assert_eq!(wrong_method.json()["error"]["code"], "method_not_allowed");

        // Health needs no auth even when credentials are absent/garbage (Host only).
        let health = request_with_host(addr, "GET", "/api/health", Some(&host), &[], None);
        assert_eq!(health.status, 200);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn web_login_cookie_csrf_origin_matrix_rotation_and_logout() {
    run_async(async {
        let dir = TestDir::new("weblogin");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");
        let body = r#"{"username":"admin","password":"admin-password-123"}"#;

        let login = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str())],
            Some(body),
        );
        assert_eq!(login.status, 200, "{}", login.body_text());
        let cookie_header = login.header("set-cookie").expect("set-cookie").to_string();
        assert!(cookie_header.starts_with(&format!("patrol_session_{port}=")));
        assert!(cookie_header.contains("Path=/"));
        assert!(cookie_header.contains("HttpOnly"));
        assert!(cookie_header.contains("SameSite=Strict"));
        assert!(!cookie_header.contains("Domain="));
        assert!(!cookie_header.contains("Secure"));
        let cookie = cookie_header.split(';').next().unwrap().to_string();
        let token_part = cookie.split_once('=').unwrap().1.to_string();
        let json = login.json();
        assert_eq!(json["user_id"], "u-admin");
        assert_eq!(json["username"], "admin");
        assert_eq!(json["role"], "admin");
        assert_eq!(json["credential_kind"], "web");
        let csrf = json["csrf"].as_str().unwrap().to_string();
        assert_eq!(csrf, json["csrf_token"].as_str().unwrap());
        assert_eq!(csrf.len(), 64);
        assert!(!login.body_text().contains("patrol_pat_"));
        assert!(!login.body_text().contains(&token_part));
        assert!(!login.body_text().contains("admin-password-123"));

        // Session GET: cookie + valid Host; Origin absent or exact accepted; divergent/null rejected.
        let session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(session.status, 200, "{}", session.body_text());
        assert_eq!(session.json()["csrf"], csrf.as_str());
        assert_eq!(session.json()["credential_kind"], "web");
        let session_origin = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", cookie.as_str()), ("Origin", origin.as_str())],
            None,
        );
        assert_eq!(session_origin.status, 200);
        for bad_origin in [
            "null",
            "https://127.0.0.1:1",
            "http://127.0.0.1:1",
            "http://sub.localhost:1",
        ] {
            let response = request(
                addr,
                "GET",
                "/api/auth/session",
                &[("Cookie", cookie.as_str()), ("Origin", bad_origin)],
                None,
            );
            assert_eq!(
                response.status,
                403,
                "{bad_origin}: {}",
                response.body_text()
            );
        }

        // Login Origin matrix: missing/null/https/other port/subdomain/duplicate all rejected.
        for extra in [
            vec![],
            vec![("Origin", "null")],
            vec![("Origin", "https://127.0.0.1:1")],
            vec![("Origin", "http://127.0.0.1:1")],
            vec![("Origin", "http://sub.127.0.0.1:1")],
            vec![("Origin", origin.as_str()), ("Origin", origin.as_str())],
        ] {
            let response = request(addr, "POST", "/api/auth/login", &extra, Some(body));
            assert_eq!(response.status, 403, "{extra:?}: {}", response.body_text());
            assert!(response.header("set-cookie").is_none());
        }
        // Missing/wrong Content-Type and duplicated Host/Origin rejected.
        let missing_ct = format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        assert_eq!(raw_response(addr, missing_ct.as_bytes()).status, 403);
        let text_ct = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str()), ("Content-Type", "text/plain")],
            Some(body),
        );
        assert_eq!(text_ct.status, 403);

        // Invalid JSON / unknown fields are 400 validation errors without secret echo.
        let invalid_json = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str())],
            Some(r#"{"username":"admin","password":"admin-password-123","extra":1}"#),
        );
        assert_eq!(invalid_json.status, 400, "{}", invalid_json.body_text());
        assert_eq!(invalid_json.json()["error"]["code"], "validation");
        assert!(invalid_json.header("set-cookie").is_none());
        let malformed = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str())],
            Some(r#"{"username":"admin""#),
        );
        assert_eq!(malformed.status, 400);
        assert!(!malformed.body_text().contains("admin-password-123"));

        // Bad password generic 401 without cookie or secret echo.
        let bad = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str())],
            Some(r#"{"username":"admin","password":"wrong-password-123"}"#),
        );
        assert_eq!(bad.status, 401);
        assert_eq!(bad.json()["error"]["code"], "invalid_credentials");
        assert!(bad.header("set-cookie").is_none());
        assert!(!bad.body_text().contains("wrong-password-123"));
        assert!(!bad.body_text().contains("admin"));

        // Login rotation revokes the previous session when the old cookie is presented.
        let raw_cookie = format!("patrol_session_{port}={token_part}");
        let rotated = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str()), ("Cookie", raw_cookie.as_str())],
            Some(body),
        );
        assert_eq!(rotated.status, 200, "{}", rotated.body_text());
        let old_session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[("Cookie", cookie.as_str())],
            None,
        );
        assert_eq!(
            old_session.status, 401,
            "old rotated session must be revoked"
        );
        let new_cookie = rotated
            .header("set-cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let new_csrf = rotated.json()["csrf"].as_str().unwrap().to_string();
        assert_ne!(new_cookie, cookie);
        assert_ne!(new_csrf, csrf);
        assert_eq!(
            request(
                addr,
                "GET",
                "/api/auth/session",
                &[("Cookie", new_cookie.as_str())],
                None
            )
            .status,
            200
        );

        // Logout requires Origin + CSRF; missing/wrong/other-session CSRF denied and audited.
        let logout_path = "/api/auth/logout";
        for extra in [
            vec![("Cookie", new_cookie.as_str()), ("Origin", origin.as_str())],
            vec![
                ("Cookie", new_cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            vec![
                ("Cookie", new_cookie.as_str()),
                ("Origin", "null"),
                ("X-Patrol-CSRF", new_csrf.as_str()),
            ],
        ] {
            let response = request(addr, "POST", logout_path, &extra, None);
            assert_eq!(response.status, 403, "{extra:?}: {}", response.body_text());
        }
        let logout = request(
            addr,
            "POST",
            logout_path,
            &[
                ("Cookie", new_cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", new_csrf.as_str()),
            ],
            None,
        );
        assert_eq!(logout.status, 200, "{}", logout.body_text());
        let cleared = logout.header("set-cookie").unwrap();
        assert!(cleared.contains("Max-Age=0"));
        assert_eq!(
            request(
                addr,
                "GET",
                "/api/auth/session",
                &[("Cookie", new_cookie.as_str())],
                None
            )
            .status,
            401
        );
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn cli_login_and_bearer_audience_rules_and_pat_expiry() {
    run_async(async {
        let dir = TestDir::new("clilogin");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        let login = cli_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200, "{}", login.body_text());
        assert!(login.header("set-cookie").is_none());
        let json = login.json();
        let pat = json["token"].as_str().unwrap().to_string();
        assert!(pat.starts_with("patrol_pat_"));
        assert_eq!(pat.len(), 11 + 64);
        assert!(patrol_auth::is_valid_pat(&pat));
        let token_id = json["token_id"].as_str().unwrap().to_string();
        assert!(token_id.starts_with("tok_"));
        let expires = json["expires_at"].as_i64().unwrap();
        assert!(
            expires >= before + PAT_DEFAULT_TTL_MS - 2_000,
            "{expires} vs {before}"
        );
        assert!(expires <= before + PAT_DEFAULT_TTL_MS + 10_000);
        assert!(!login.body_text().contains("admin-password-123"));
        assert!(!login.body_text().contains("cookie"));

        // CLI login rejects any Origin, Cookie, Authorization, wrong/duplicate/missing marker.
        let body = r#"{"username":"admin","password":"admin-password-123"}"#;
        for (headers, label) in [
            (
                vec![("Origin", format!("http://{host}"))],
                "matching origin",
            ),
            (vec![("Origin", "null".to_string())], "origin null"),
            (vec![("Cookie", "x=1".to_string())], "cookie"),
            (vec![("Authorization", format!("Bearer {pat}"))], "bearer"),
            (vec![("X-Patrol-Client", "web".to_string())], "wrong marker"),
            (
                vec![
                    ("X-Patrol-Client", "cli".to_string()),
                    ("X-Patrol-Client", "cli".to_string()),
                ],
                "duplicate marker",
            ),
            (
                vec![("Content-Type", "text/plain".to_string())],
                "wrong content-type",
            ),
            (
                vec![("Host", "127.0.0.1:1".to_string())],
                "wrong host duplicate",
            ),
        ] {
            let mut extra: Vec<(&str, &str)> =
                headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("X-Patrol-Client"))
            {
                extra.push(("X-Patrol-Client", "cli"));
            }
            let response = request(addr, "POST", "/api/auth/cli/login", &extra, Some(body));
            assert_eq!(response.status, 403, "{label}: {}", response.body_text());
            assert!(response.header("set-cookie").is_none());
            assert!(!response.body_text().contains("patrol_pat_"));
        }
        // Missing marker.
        let missing = request(addr, "POST", "/api/auth/cli/login", &[], Some(body));
        assert_eq!(missing.status, 403);

        // Bearer CLI audience: Host + JSON, no Origin, no Cookie.
        let auth = format!("Bearer {pat}");
        let session = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(session.status, 200, "{}", session.body_text());
        assert_eq!(session.json()["credential_kind"], "cli");
        assert_eq!(session.json()["token_id"], token_id.as_str());
        assert!(session.json()["csrf"].is_null());
        for (headers, expected) in [
            (
                vec![
                    ("Authorization", auth.as_str()),
                    ("Content-Type", "application/json"),
                    ("Origin", "http://127.0.0.1:1"),
                ],
                403,
            ),
            (
                vec![
                    ("Authorization", auth.as_str()),
                    ("Content-Type", "application/json"),
                    ("Cookie", "patrol_session_1=x"),
                ],
                403,
            ),
            (vec![("Authorization", auth.as_str())], 403),
            (
                vec![
                    ("Authorization", auth.as_str()),
                    ("Content-Type", "text/plain"),
                ],
                403,
            ),
        ] {
            let response = request(addr, "GET", "/api/auth/session", &headers, None);
            assert_eq!(
                response.status,
                expected,
                "{headers:?}: {}",
                response.body_text()
            );
        }
        // Duplicate Authorization header and invalid PAT.
        let duplicated = format!(
            "GET /api/auth/session HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {pat}\r\nAuthorization: Bearer {pat}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(raw_response(addr, duplicated.as_bytes()).status, 403);
        let bad_pat = format!("Bearer patrol_pat_{}", "0".repeat(64));
        let invalid = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", bad_pat.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(invalid.status, 401);
        let missing_auth = request(addr, "GET", "/api/auth/session", &[], None);
        assert_eq!(missing_auth.status, 401);

        // Token list and revoke-all over bearer CLI also require Host+JSON and work without CSRF.
        let list = request(
            addr,
            "GET",
            "/api/auth/tokens",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(list.status, 200, "{}", list.body_text());
        let tokens = list.json()["tokens"].as_array().unwrap().clone();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0]["id"], token_id.as_str());
        assert!(!list.body_text().contains(&pat));
        let revoke_all = request(
            addr,
            "POST",
            "/api/auth/tokens/revoke-all",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            Some("{}"),
        );
        assert_eq!(revoke_all.status, 200, "{}", revoke_all.body_text());
        assert_eq!(revoke_all.json()["revoked"], 1);
        let after = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", auth.as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(after.status, 401);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );

        // PAT TTL is 90 days in the store (created_at/expires_at delta).
        let store =
            patrol_store::Store::open(patrol_store::StoreConfig::new(&state), before).unwrap();
        let view = store.read_view().unwrap();
        let token = view.token_by_id(&token_id).unwrap().unwrap();
        assert_eq!(
            token.expires_at.unwrap() - token.created_at,
            PAT_DEFAULT_TTL_MS
        );
        drop(view);
        drop(store);
    });
}

#[test]
fn web_mutations_csrf_cross_session_host_password_change_and_tokens() {
    run_async(async {
        let dir = TestDir::new("csrf");
        let state = dir.state();
        seed_default_users(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");

        let (cookie, csrf, login) = web_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200);
        let (other_cookie, other_csrf, _) = web_login(addr, "admin", "admin-password-123");
        assert_ne!(cookie, other_cookie);
        assert_ne!(csrf, other_csrf);
        let pat = pat_for(addr, "admin", "admin-password-123");

        // Cookie + Bearer together rejected even on read routes.
        let mixed = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Cookie", cookie.as_str()),
                ("Authorization", format!("Bearer {pat}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(mixed.status, 403);

        // Web add: missing/wrong/other-session/cross-host CSRF rejected.
        let add_body = r#"{"request_id":"csrf-1","repo":"repo","key":"CSRF","title":"T"}"#;
        let wrong_csrf = "0".repeat(64);
        for (extra, label) in [
            (
                vec![("Cookie", cookie.as_str()), ("Origin", origin.as_str())],
                "missing csrf",
            ),
            (
                vec![
                    ("Cookie", cookie.as_str()),
                    ("Origin", origin.as_str()),
                    ("X-Patrol-CSRF", wrong_csrf.as_str()),
                ],
                "wrong csrf",
            ),
            (
                vec![
                    ("Cookie", cookie.as_str()),
                    ("Origin", origin.as_str()),
                    ("X-Patrol-CSRF", other_csrf.as_str()),
                ],
                "other session csrf",
            ),
            (
                vec![
                    ("Cookie", cookie.as_str()),
                    ("Origin", origin.as_str()),
                    ("X-Patrol-CSRF", csrf.as_str()),
                    ("X-Patrol-CSRF", csrf.as_str()),
                ],
                "duplicate csrf",
            ),
        ] {
            let response = request(addr, "POST", "/api/cards", &extra, Some(add_body));
            assert_eq!(response.status, 403, "{label}: {}", response.body_text());
        }
        // Valid CSRF on matching origin creates card; wrong origin rejected even with valid csrf.
        let wrong_origin = request(
            addr,
            "POST",
            "/api/cards",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", "http://localhost:1"),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(add_body),
        );
        assert_eq!(wrong_origin.status, 403);
        let ok_add = request(
            addr,
            "POST",
            "/api/cards",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(add_body),
        );
        assert_eq!(ok_add.status, 200, "{}", ok_add.body_text());
        assert_eq!(ok_add.json()["card"]["created_by"], "u-admin");

        // CSRF is bound to Host: a token derived for localhost fails on 127.0.0.1 and succeeds
        // when both Host and Origin are localhost:<port>.
        let raw_session = cookie.split_once('=').unwrap().1;
        let local_host = format!("localhost:{port}");
        let local_origin = format!("http://{local_host}");
        let local_csrf = patrol_auth::csrf_token(
            &patrol_auth::ValidatedHost::parse(&local_host, port).unwrap(),
            raw_session,
        );
        let cross_host = request_with_host(
            addr,
            "POST",
            "/api/cards",
            Some(host.as_str()),
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", local_csrf.as_str()),
            ],
            Some(r#"{"request_id":"csrf-cross","repo":"repo","key":"CSRF-CROSS","title":"T"}"#),
        );
        assert_eq!(cross_host.status, 403, "{}", cross_host.body_text());
        let local_host_add = request_with_host(
            addr,
            "POST",
            "/api/cards",
            Some(local_host.as_str()),
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", local_origin.as_str()),
                ("X-Patrol-CSRF", local_csrf.as_str()),
            ],
            Some(r#"{"request_id":"csrf-local","repo":"repo","key":"CSRF-LOCAL","title":"T"}"#),
        );
        assert_eq!(local_host_add.status, 200, "{}", local_host_add.body_text());

        // Change password: missing csrf, wrong current, short new, then success + revocation.
        let change_body =
            r#"{"current_password":"admin-password-123","new_password":"new-admin-password-456"}"#;
        let missing_csrf = request(
            addr,
            "POST",
            "/api/auth/change-password",
            &[("Cookie", cookie.as_str()), ("Origin", origin.as_str())],
            Some(change_body),
        );
        assert_eq!(missing_csrf.status, 403);
        let wrong_current = request(
            addr,
            "POST",
            "/api/auth/change-password",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(
                r#"{"current_password":"wrong-password-123","new_password":"new-admin-password-456"}"#,
            ),
        );
        assert_eq!(wrong_current.status, 401);
        assert!(!wrong_current.body_text().contains("wrong-password-123"));
        let short_new = request(
            addr,
            "POST",
            "/api/auth/change-password",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(r#"{"current_password":"admin-password-123","new_password":"short"}"#),
        );
        assert_eq!(short_new.status, 400, "{}", short_new.body_text());
        let changed = request(
            addr,
            "POST",
            "/api/auth/change-password",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(change_body),
        );
        assert_eq!(changed.status, 200, "{}", changed.body_text());
        // All sessions and PATs revoked; old password fails; new works.
        assert_eq!(
            request(
                addr,
                "GET",
                "/api/auth/session",
                &[("Cookie", cookie.as_str())],
                None
            )
            .status,
            401
        );
        assert_eq!(
            request(
                addr,
                "GET",
                "/api/auth/session",
                &[("Cookie", other_cookie.as_str())],
                None
            )
            .status,
            401
        );
        let old_pat = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", format!("Bearer {pat}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(old_pat.status, 401);
        assert_eq!(cli_login(addr, "admin", "admin-password-123").status, 401);
        let new_pat_login = cli_login(addr, "admin", "new-admin-password-456");
        assert_eq!(new_pat_login.status, 200);
        let (cookie2, csrf2, login2) = web_login(addr, "admin", "new-admin-password-456");
        assert_eq!(login2.status, 200);

        // Own token list/revoke/revoke-all via web session.
        let token_id = new_pat_login.json()["token_id"]
            .as_str()
            .unwrap()
            .to_string();
        let new_pat = new_pat_login.json()["token"].as_str().unwrap().to_string();
        let list = request(
            addr,
            "GET",
            "/api/auth/tokens",
            &[("Cookie", cookie2.as_str())],
            None,
        );
        assert_eq!(list.status, 200, "{}", list.body_text());
        assert!(!list.body_text().contains(&new_pat));
        let listed = list.json()["tokens"].as_array().unwrap().clone();
        assert_eq!(
            listed.len(),
            2,
            "old revoked token remains listed as metadata"
        );
        assert!(listed.iter().any(|token| token["id"] == token_id.as_str()));
        let revoke_missing_csrf = request(
            addr,
            "POST",
            &format!("/api/auth/tokens/{token_id}/revoke"),
            &[("Cookie", cookie2.as_str()), ("Origin", origin.as_str())],
            Some("{}"),
        );
        assert_eq!(revoke_missing_csrf.status, 403);
        let revoke = request(
            addr,
            "POST",
            &format!("/api/auth/tokens/{token_id}/revoke"),
            &[
                ("Cookie", cookie2.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf2.as_str()),
            ],
            Some("{}"),
        );
        assert_eq!(revoke.status, 200, "{}", revoke.body_text());
        let revoked_pat = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", format!("Bearer {new_pat}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(revoked_pat.status, 401);
        // Revoke via body route + revoke-all.
        let pat2 = pat_for(addr, "admin", "new-admin-password-456");
        let token2_list = request(
            addr,
            "GET",
            "/api/auth/tokens",
            &[
                ("Authorization", format!("Bearer {pat2}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        )
        .json();
        let token2_id = token2_list["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .find(|token| token["revoked_at"].is_null())
            .expect("active pat2 token")["id"]
            .as_str()
            .unwrap()
            .to_string();
        let revoke_body = request(
            addr,
            "POST",
            "/api/auth/tokens/revoke",
            &[
                ("Cookie", cookie2.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf2.as_str()),
            ],
            Some(&format!(r#"{{"token_id":"{token2_id}"}}"#)),
        );
        assert_eq!(revoke_body.status, 200, "{}", revoke_body.body_text());
        let pat3 = pat_for(addr, "admin", "new-admin-password-456");
        let revoke_all = request(
            addr,
            "POST",
            "/api/auth/tokens/revoke-all",
            &[
                ("Cookie", cookie2.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf2.as_str()),
            ],
            Some("{}"),
        );
        assert_eq!(revoke_all.status, 200, "{}", revoke_all.body_text());
        assert_eq!(revoke_all.json()["revoked"], 1);
        let revoked3 = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", format!("Bearer {pat3}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(revoked3.status, 401);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn login_throttle_returns_429_with_retry_after_and_generic_body() {
    run_async(async {
        let dir = TestDir::new("throttle");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let origin = origin_for(addr);
        let wrong = r#"{"username":"admin","password":"wrong-password-123"}"#;
        for index in 0..5 {
            let response = request(
                addr,
                "POST",
                "/api/auth/login",
                &[("Origin", origin.as_str())],
                Some(wrong),
            );
            assert_eq!(response.status, 401, "attempt {index}");
        }
        let throttled = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str())],
            Some(wrong),
        );
        assert_eq!(throttled.status, 429, "{}", throttled.body_text());
        assert_eq!(throttled.json()["error"]["code"], "throttled");
        let retry_after: u64 = throttled
            .header("retry-after")
            .expect("Retry-After header")
            .parse()
            .expect("numeric Retry-After");
        assert!(retry_after >= 1);
        assert!(!throttled.body_text().contains("wrong-password-123"));
        // Even the correct password is throttled while the window is active.
        let correct = request(
            addr,
            "POST",
            "/api/auth/login",
            &[("Origin", origin.as_str())],
            Some(r#"{"username":"admin","password":"admin-password-123"}"#),
        );
        assert_eq!(correct.status, 429);
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn inherited_origin_content_type_dto_cookie_csrf_and_security_header_rules() {
    run_async(async {
        let dir = TestDir::new("auth-inherited");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");
        let (cookie, csrf, login) = web_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200);
        let pat_response = cli_login(addr, "admin", "admin-password-123");
        assert_eq!(pat_response.status, 200);
        let pat = pat_response.json()["token"].as_str().unwrap().to_string();
        let token_id = pat_response.json()["token_id"]
            .as_str()
            .unwrap()
            .to_string();

        let assert_security_headers = |response: &HttpResponse| {
            assert_eq!(response.header("cache-control"), Some("no-store"));
            assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
        };
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_security_headers(&health);
        let bad_health =
            request_with_host(addr, "GET", "/api/health", Some("127.0.0.1:1"), &[], None);
        assert_eq!(bad_health.status, 403);
        assert_security_headers(&bad_health);
        let unknown = request(addr, "GET", "/api/unknown", &[], None);
        assert_eq!(unknown.status, 404);
        assert_security_headers(&unknown);
        assert_security_headers(&login);

        // Login web rejects any Authorization header (even with valid Origin/JSON).
        let login_with_auth = request(
            addr,
            "POST",
            "/api/auth/login",
            &[
                ("Origin", origin.as_str()),
                ("Authorization", format!("Bearer {pat}").as_str()),
            ],
            Some(r#"{"username":"admin","password":"admin-password-123"}"#),
        );
        assert_eq!(
            login_with_auth.status,
            403,
            "{}",
            login_with_auth.body_text()
        );
        assert!(login_with_auth.header("set-cookie").is_none());

        // Web mutation without Origin is rejected.
        let add_body = r#"{"request_id":"no-origin","repo":"repo","key":"NO-ORIGIN","title":"T"}"#;
        let no_origin = request(
            addr,
            "POST",
            "/api/cards",
            &[
                ("Cookie", cookie.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
                ("Content-Type", "application/json"),
            ],
            Some(add_body),
        );
        assert_eq!(no_origin.status, 403, "{}", no_origin.body_text());

        // Raw request without Content-Type.
        let raw_without_ct = |method: &str, path: &str, headers: &[(&str, &str)], body: &str| {
            let mut raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
                body.len()
            );
            for (name, value) in headers {
                raw.push_str(&format!("{name}: {value}\r\n"));
            }
            raw.push_str("\r\n");
            raw.push_str(body);
            raw_response(addr, raw.as_bytes())
        };

        // add without Content-Type -> 403 and no card created.
        let no_ct_add = raw_without_ct(
            "POST",
            "/api/cards",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            r#"{"request_id":"no-ct","repo":"repo","key":"NO-CT","title":"T"}"#,
        );
        assert_eq!(no_ct_add.status, 403, "{}", no_ct_add.body_text());
        let board = request(
            addr,
            "GET",
            "/api/board?repo=repo",
            &[("Cookie", cookie.as_str()), ("Origin", origin.as_str())],
            None,
        );
        assert_eq!(board.status, 200);
        assert_eq!(board.json()["cards"].as_array().unwrap().len(), 0);

        // X-CSRF-Token alias works on a valid web mutation and returns security headers.
        let with_alias = request(
            addr,
            "POST",
            "/api/cards",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-CSRF-Token", csrf.as_str()),
            ],
            Some(r#"{"request_id":"csrf-alias","repo":"repo","key":"ALIAS","title":"T"}"#),
        );
        assert_eq!(with_alias.status, 200, "{}", with_alias.body_text());
        assert_security_headers(&with_alias);

        // Unknown fields in change-password and revoke DTOs -> 400 validation, no effect.
        let extra_change = request(
            addr,
            "POST",
            "/api/auth/change-password",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(
                r#"{"current_password":"admin-password-123","new_password":"new-admin-password-456","extra":1}"#,
            ),
        );
        assert_eq!(extra_change.status, 400, "{}", extra_change.body_text());
        assert_eq!(extra_change.json()["error"]["code"], "validation");
        let extra_revoke = request(
            addr,
            "POST",
            "/api/auth/tokens/revoke",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            Some(&format!(r#"{{"token_id":"{token_id}","extra":1}}"#)),
        );
        assert_eq!(extra_revoke.status, 400, "{}", extra_revoke.body_text());
        assert_eq!(extra_revoke.json()["error"]["code"], "validation");

        // change-password and both revoke routes require Content-Type JSON.
        let no_ct_change = raw_without_ct(
            "POST",
            "/api/auth/change-password",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            r#"{"current_password":"admin-password-123","new_password":"new-admin-password-456"}"#,
        );
        assert_eq!(no_ct_change.status, 403, "{}", no_ct_change.body_text());
        let no_ct_revoke_body = raw_without_ct(
            "POST",
            "/api/auth/tokens/revoke",
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            &format!(r#"{{"token_id":"{token_id}"}}"#),
        );
        assert_eq!(
            no_ct_revoke_body.status,
            403,
            "{}",
            no_ct_revoke_body.body_text()
        );
        let no_ct_revoke_path = raw_without_ct(
            "POST",
            &format!("/api/auth/tokens/{token_id}/revoke"),
            &[
                ("Cookie", cookie.as_str()),
                ("Origin", origin.as_str()),
                ("X-Patrol-CSRF", csrf.as_str()),
            ],
            "{}",
        );
        assert_eq!(
            no_ct_revoke_path.status,
            403,
            "{}",
            no_ct_revoke_path.body_text()
        );

        // Token/password unchanged after rejected mutations (PAT still authenticates, old password
        // still logs in).
        let still_valid = request(
            addr,
            "GET",
            "/api/auth/session",
            &[
                ("Authorization", format!("Bearer {pat}").as_str()),
                ("Content-Type", "application/json"),
            ],
            None,
        );
        assert_eq!(still_valid.status, 200, "{}", still_valid.body_text());
        assert_eq!(cli_login(addr, "admin", "admin-password-123").status, 200);

        // Duplicate session cookie (same header and duplicate Cookie headers) -> 403.
        let raw_cookie_pair = cookie.as_str();
        let duplicate_same_header = raw_response(
            addr,
            format!(
                "GET /api/auth/session HTTP/1.1\r\nHost: {host}\r\nCookie: {raw_cookie_pair}; {raw_cookie_pair}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            duplicate_same_header.status,
            403,
            "{}",
            duplicate_same_header.body_text()
        );
        let duplicate_headers = raw_response(
            addr,
            format!(
                "GET /api/auth/session HTTP/1.1\r\nHost: {host}\r\nCookie: {raw_cookie_pair}\r\nCookie: {raw_cookie_pair}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(
            duplicate_headers.status,
            403,
            "{}",
            duplicate_headers.body_text()
        );

        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}

#[test]
fn extreme_exponent_login_numbers_are_validation_400_without_panic() {
    run_async(async {
        let dir = TestDir::new("auth-extreme-exponents");
        let state = dir.state();
        seed_admin(&state);
        let server = start(ServerConfig::new(&state, 0)).await.unwrap();
        let addr = server.local_addr();
        let port = addr.port();
        let host = format!("127.0.0.1:{port}");
        let origin = format!("http://{host}");
        let tokens = [
            "0.0e-2147483648",
            "1.5e-2147483648",
            "0e-2147483648",
            "1.5e2147483647",
            "0.0e2147483647",
            "0e2147483647",
            "1.5e-2147483647",
            "1.5e2147483646",
            "811212085039910.2",
            "2.9802322387695312e-08",
            "9007199254740993.0",
            "0.1234567890123456789",
        ];
        for token in tokens {
            for body in [
                format!(r#"{{"username":{token},"password":"admin-password-123"}}"#),
                format!(r#"{{"username":"admin","password":{token}}}"#),
            ] {
                let response = request(
                    addr,
                    "POST",
                    "/api/auth/login",
                    &[("Origin", origin.as_str())],
                    Some(&body),
                );
                assert_eq!(
                    response.status,
                    400,
                    "{token} / {body}: {}",
                    response.body_text()
                );
                assert_eq!(response.json()["error"]["code"], "validation");
                assert!(!response.body_text().contains("panic"));
                assert!(!response.body_text().contains("overflow"));
            }
        }
        // Server stayed alive and normal login works after all rejected requests.
        let health = request(addr, "GET", "/api/health", &[], None);
        assert_eq!(health.status, 200, "{}", health.body_text());
        let (_, _, login) = web_login(addr, "admin", "admin-password-123");
        assert_eq!(login.status, 200, "{}", login.body_text());
        assert_eq!(
            server.shutdown().await,
            patrol_server::ShutdownOutcome::Graceful
        );
    });
}
